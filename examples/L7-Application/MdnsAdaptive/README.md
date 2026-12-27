# MdnsAdaptive - stay discoverable on a crowded channel without adding to the noise

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_MDNS`, `PROTOCORE_ENABLE_PROMISC`, `PROTOCORE_ENABLE_WIFI_SNIFFER`, `PROTOCORE_ENABLE_MDNS_ADAPTIVE`

## What this example teaches

An mDNS record leaves the network cache at the end of its TTL. Thus a device must announce again, so that
other devices can find it. But each extra announcement on a busy 2.4 GHz channel only adds collisions.
This connects three parts of the library, and thus the announcement rate follows the traffic on the air:

```
promiscuous capture (network_drivers/datalink/promisc)     -> a live frame count = RF contention
beacon scheduler   (network_drivers/application/mdns_adaptive) -> backs the interval off when busy, recovers when quiet
mDNS TXT re-apply  (network_drivers/application/mdns_service)  -> re-announces with no goodbye (a refresh, not an evict)
```

## Why the contention signal is promiscuous mode, not a socket

A second socket bound to `224.0.0.251:5353`, to count each announcement, **breaks the responder**.

When it binds after the ESP-IDF mdns responder, the join fails. When it binds before the responder, the
responder only announces. Its service still comes into view in `avahi-browse`, but each SRV/TXT/A query
has a timeout. Thus other devices cannot find the device, and there is no signal.

The stack gives a datagram to the first block that matches. A second block on the same port as the block
of the responder does not get a copy.

Promiscuous mode is a **callback of the radio layer**, and not a socket. It never touches the sockets of
the responder. Thus other devices still find the record while the count runs, and this example verifies
that on hardware.

The cost is that it owns the radio in promiscuous mode, fixed to the channel of the station itself. Thus
it cannot run at the same time as the live channel hop binding of `wifi_sniffer`.

## The adaptive range is bounded by the TTL

You cannot increase the interval past the TTL. Then the record leaves each cache before the next refresh,
and other devices cannot find the device. That is the exact opposite of the purpose. Thus:

- the base interval is **TTL/2** (two refresh cycles in each TTL, with a good margin),
- `MdnsAdaptive.begin()` puts the **cap of the backoff at ~7/8 of the TTL**, whatever `max_interval_ms` you
  ask for.

Thus the adaptive range is always `[TTL/2, ~TTL)`. A short TTL gives a narrow range, and a longer TTL gives
more space for the backoff. This example uses a 30 s TTL, and thus the interval is easy to watch.

## Verified on hardware

**Verified on hardware**, on an **ESP32-S3**, with `avahi` on a LAN peer.

**Coexistence**: the rule of the section above. While the promiscuous capture and the adaptive
announcement schedule run:

```
$ avahi-resolve -n adaptive.local
adaptive.local  192.168.1.163

$ avahi-browse -rt _http._tcp
=  wlan0 IPv4 adaptive   Web Site   local
   hostname = [adaptive.local]
   address  = [192.168.1.163]
   port     = [80]
   txt      = ["role=sensor"]
```

A, SRV and TXT all resolve. The responder works correctly while the capture runs.

**Backoff from real contention**: a build with the threshold below the ambient traffic on the connected
channel, and thus real frames cross it:

```
interval=15000ms contention=0  announces=0   <- base cadence (TTL/2)
interval=25000ms contention=4  announces=0   <- real ambient frames drove the backoff...
interval=25000ms contention=12 announces=0   <- ...and it capped at 25 s, below the 30 s TTL
interval=25000ms contention=10 announces=1   <- refresher fired on the adaptive schedule
```

The interval goes up when the real frame count of a window crosses the threshold. It **stops at the safe
cap**, and does not go past the TTL. The host test `native_mdns_adaptive` covers the recovery. After a
window with no frames, the interval goes back to half of its value, toward the base. A live channel is
never quiet for a whole window, and thus this text does not show it.

## Routes

| HttpRoute | What it does                                                 |
| --------- | ------------------------------------------------------------ |
| `/mdns`   | `{"interval_ms":N,"contention":N,"announces":N,"channel":N}` |

## Config

```cpp
MdnsAdaptiveCfg cfg;
cfg.key = "role";            // an existing TXT key, re-applied unchanged to re-announce
cfg.value = "sensor";
cfg.ttl_s = 30;              // base cadence = TTL/2 = 15 s
cfg.max_interval_ms = 25000; // requested ceiling (capped at ~7/8 of the TTL regardless)
cfg.hi_contention = 40;      // >= 40 frames/window counts as "busy"
cfg.window_ms = 1000;        // contention sampling window
protocore_mdns_adaptive_begin(&cfg);
// then protocore_mdns_adaptive_tick() every loop
```

## Build footprint

| Board    | Flash           |
| -------- | --------------- |
| ESP32    | 780,361 B (59%) |
| ESP32-S3 | 939,995 B (71%) |

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_MDNS=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_PROMISC=1 -DPROTOCORE_ENABLE_WIFI_SNIFFER=1 -DPROTOCORE_ENABLE_MDNS_ADAPTIVE=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/MdnsAdaptive/MdnsAdaptive.ino
```
