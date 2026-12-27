# DiffServ - QoS marking (RFC 2474) on outbound traffic

**Layer:** L4 Transport · **Build flags:** `PROTOCORE_ENABLE_DIFFSERV`

## What this example teaches

DiffServ (RFC 2474) puts a 6-bit **DSCP** in the DS field of the IP header (the
high 6 bits of the IPv4 TOS / IPv6 Traffic-Class byte). A switch, router or Wi-Fi AP
that knows QoS reads that class, and gives the packet its priority. Real time and safety traffic with the
mark **Expedited Forwarding** (EF, DSCP 46) goes before best effort traffic. The Wi-Fi driver maps it into
the top 802.11e WMM access categories.

With `PROTOCORE_ENABLE_DIFFSERV`, the transport writes the DSCP into the TOS field of the pcb when it
accepts or connects each connection. Thus the send hot path gets no extra work. Two levels of control, coarse to fine:

```cpp
#include "network_drivers/transport/diffserv/diffserv.h"

DiffServV.dscp = PROTOCORE_DSCP_EF;               // every outbound TCP connection (accepted and client)
DiffServ.set_default(protocore_diffserv_span());
TcpListenerV.bind.port = 8080;                    // every connection accepted on one port
TcpListenerV.bind.dscp = PROTOCORE_DSCP_CS6;
TcpListener.set_dscp(protocore_tcp_listener_span());
DiffServ.set_udp(protocore_diffserv_span());      // outbound UDP datagrams
```

A live connection holds the mark that it starts with. RFC 9293 sec 3.9.2 SHLD-23 says that an application should not
change the DS field during a connection. Thus the port is the finest level.

A DSCP of `0` means best effort (no mark). The library defines some code points for your use
(`PROTOCORE_DSCP_EF` 46, `PROTOCORE_DSCP_CS6` 48, `PROTOCORE_DSCP_AF41` 34, `PROTOCORE_DSCP_AF31` 26). The
transport accepts each value from `0` to `63`. That is useful to **put each tag that you want on traffic in
a network test**, and not only the classes that the standards define.

This sketch marks each connection EF by default. It marks each connection on port 8080 CS6, to show the
value of a listener that replaces the default.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DIFFSERV=1 -DMAX_CONNS=2" \
  --lib="." examples/L4-Transport/DiffServ/DiffServ.ino
```

Flash it, then read the DSCP straight off the wire from another machine on the LAN:

```sh
sudo tcpdump -i <iface> -v host <board-ip> and tcp &
curl http://<board-ip>/        # response packets: tos 0xb8  (EF,  DSCP 46)
curl http://<board-ip>:8080/   # response packets: tos 0xc0  (CS6, DSCP 48)
```

The mark applies from the first data segment of a connection. The SYN-ACK stays best effort, because the
stack sends it before each application callback. The DS field of the block that listens does not go on to
it.

## Annotated source

The complete sketch ([`DiffServ.ino`](DiffServ.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file DiffServ.ino
 * @brief DiffServ QoS marking (RFC 2474): stamp outbound traffic with a DSCP.
 *
 * With PROTOCORE_ENABLE_DIFFSERV the transport writes the 6-bit DSCP into the IP DS field of outbound traffic so
 * a QoS-aware network - and the Wi-Fi WMM access-category mapping - prioritizes it over best-effort.
 *
 *   - DiffServ.set_default   -> every outbound TCP connection starts with this mark: EF (46) here
 *   - TcpListener.set_dscp   -> every connection accepted on one port takes its own mark: CS6 (48) on :8080
 *   - DiffServ.set_udp       -> outbound UDP datagrams take this mark
 *
 * A live connection keeps the mark it starts with. RFC 9293 sec 3.9.2 SHLD-23: an application does not change the
 * DS field during a connection. Thus the port is the finest level.
 *
 * Verify on the wire (from a machine on the same LAN):
 *   sudo tcpdump -i <iface> -v host <board-ip> and tcp
 * Responses on :80 carry tos 0xb8 (EF, DSCP 46); responses on :8080 carry tos 0xc0 (CS6, DSCP 48).
 */

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/transport/diffserv/diffserv.h"
#include "network_drivers/transport/tcp/server/server.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";
static const embed_u16 MARKED_PORT = 8080; // the listener whose connections take CS6

// GET / - the response carries the mark of the port that the request came in on.
void handle_root(embed_u8 slot, HttpReq *req)
{
    (void)req;
    send_text(slot, 200, "text/plain", "marked by its port: EF (46) on :80, CS6 (48) on :8080\n");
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

    // Mark every outbound TCP connection Expedited Forwarding, and outbound UDP too. A DSCP of 0 would
    // mean best-effort (no marking). Set before begin_http() so listeners pick it up.
    DiffServV.dscp = PROTOCORE_DSCP_EF;
    DiffServ.set_default(protocore_diffserv_span());
    DiffServ.set_udp(protocore_diffserv_span());

    on_http("/", HTTP_GET, handle_root);
    begin_http(80, EMBED_NULL);

    // A second HTTP port, whose accepted connections take CS6 in place of the default.
    listen(MARKED_PORT, PROTO_HTTP);
    TcpListenerV.bind.port = MARKED_PORT;
    TcpListenerV.bind.dscp = PROTOCORE_DSCP_CS6;
    TcpListener.set_dscp(protocore_tcp_listener_span());
    Serial.printf("DiffServ server on :80 (EF) and :%u (CS6)\n", (unsigned)MARKED_PORT);
}

void loop()
{
    handle();
}
```
