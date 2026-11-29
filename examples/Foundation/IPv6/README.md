# IPv6 - serve over IPv6 (dual-stack)

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_IPV6`

## What this example teaches

The server is **already dual stack**. Each TCP and UDP listener binds `IPADDR_TYPE_ANY`. Thus when the
interface has an IPv6 address, the server answers over v6 and v4. You only turn on IPv6 for the network
interface:

```cpp
PhysicalV.wifi.ssid = SSID;
PhysicalV.wifi.password = PASSWORD;
Physical.wifi_init(protocore_physical_span());
while (!protocore_physical_wifi_up()) delay(250);
Physical.ip6->init();            // enable IPv6 (SLAAC) on the Wi-Fi netif
while (!Physical.ip6->ready()) delay(250); // waits for a global (routable) v6 address
```

`PROTOCORE_ENABLE_IPV6` controls the start. `Physical.ip6->init()` turns on IPv6 on the `netif`. SLAAC
gives a `fe80::` link-local address, and also a global address when a router sends a prefix.
`Physical.ip6->global_addr()` reads the global address directly from lwIP into a `protocore_ip`.

## The protocore_ip address core

`network_drivers/network/ip.h` is one type for v4 and v6, with a tag for the family, and with:

- **`protocore_ip_parse()`** - RFC 4291 text (four decimal parts with dots for v4. For v6, the `::` in place
  of zeros, and the `::ffff:a.b.c.d` end with a v4 address in it).
- **`Ip.format()`** - the RFC 5952 canonical form: small letters, no leading zeros, the longest run of
  zeros compressed, and a v4-mapped address with dots.
- **`Ip.classify()`** - loopback / link-local / private ULA / multicast / global.

It is pure, and the host test `pio test -e native_ip` covers it. Thus the address code has its test away
from the device. The start of the `netif` is for the ESP32 only.

## Try it

Flash, open Serial @ 115200 for the addresses, then (note the brackets and `curl -g`):

```sh
curl -g "http://[2001:db8::abcd]/"     # your printed global address
```

## A note on the build flag

The flag must get to the whole library build:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_IPV6=1" \
  --lib="." examples/Foundation/IPv6/IPv6.ino
```

Requires an lwIP built with `LWIP_IPV6=1` (the stock Arduino-ESP32 core ships it). In the
Arduino IDE the `build_opt.h` beside this sketch sets the flag for you.
