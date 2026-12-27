# WifiCapture - capture 802.11 on Wi-Fi, forward to Ethernet

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_PROMISC`, `PROTOCORE_ENABLE_FORWARD`,
`PROTOCORE_ENABLE_ETHERNET`, `ETH_PHY_*`

## What this example teaches

A **wireless tap**. Put the radio in promiscuous (monitor) mode. Then forward each captured frame out of the
wired interface to a collector: "capture on Wi-Fi, forward to Ethernet". It connects three current parts
together:

```
Wi-Fi radio ─protocore_promisc_begin()→ sink ─protocore_forward_ingress()→ ETH send cb ─UDP→ collector
```

- **`network_drivers/datalink/promisc`** puts the radio in promiscuous mode (`protocore_promisc_begin(channel, sink)`) and
  delivers each raw 802.11 frame (plus RSSI + channel) to your sink. Capture is strictly passive
  (no injection).
- **`services/forward`** (the forward plane) is a bridge between interfaces. Register a Wi-Fi source and an
  Ethernet destination, and add a `WIFI → ETH` ALLOW rule. Give it a rate cap, and thus a busy channel
  cannot flood the uplink. The plane gives each input frame to the send callback of the Ethernet interface.
- The **Ethernet egress** here puts each frame in a **libpcap record**. It uses
  `protocore_pcap_record_header()` from `shared/pcap/pcap.h`, with the link type
  `PROTOCORE_DLT_IEEE802_11`. It sends the record over UDP to the collector with `Udp.client->sendto()`,
  which uses the wired default route.

On the collector, receive each UDP datagram, and put one
`protocore_pcap_global_header(..., PROTOCORE_DLT_IEEE802_11)` before them. Then you have a `.pcap` that
**Wireshark** opens directly as 802.11.

## Filtering

Forward only what you want, with the input **ACL** of the plane (`protocore_forward_acl_add()`). For
example, match on the frame control byte to forward only management frames, or deny a specific BSSID. The
pure `wifi_frame_parse()` helper reads the 802.11 header: the type/subtype, the `src`/`dst`/`bssid` layout
for each To DS / From DS value, and the sequence number. Use it to filter or to add notes in your sink.
The host test `pio test -e native_promisc` covers the parser and the PCAP frame format. The radio is for
the ESP32 only.

## Throughput note

This example calls `protocore_forward_ingress()` directly in the capture callback for clarity. On a
busy channel, copy the frame, and post it to the **FORWARD lane** of the preempt queue
(`PROTOCORE_ENABLE_PREEMPT_QUEUE`) in its place. Thus the radio callback does little work, and a dedicated
task runs the plane. The DMA input path uses the same pattern.

## A note on the build flag

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_PROMISC=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_FORWARD=1 -DPROTOCORE_ENABLE_ETHERNET=1 -DETH_PHY_TYPE=ETH_PHY_LAN8720 -DETH_PHY_ADDR=1 -DETH_PHY_POWER=-1 -DETH_PHY_MDC=23 -DETH_PHY_MDIO=18 -DETH_CLK_MODE=ETH_CLOCK_GPIO0_IN -DMAX_CONNS=2" \
  --lib="." examples/Peripherals/WifiCapture/WifiCapture.ino
```

In the Arduino IDE the `build_opt.h` beside this sketch sets the flags for you. Needs an ESP32
with an Ethernet PHY to run.
