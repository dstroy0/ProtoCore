# CanCapture - listen-only CAN capture, forwarded to Ethernet

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_BUS_CAPTURE`, `PROTOCORE_ENABLE_FORWARD`,
`PROTOCORE_ENABLE_ETHERNET`, `ETH_PHY_*`

## What this example teaches

The wired sibling of [WifiCapture](../WifiCapture/). Put the CAN (TWAI) controller of the ESP32 in
**listen only** mode. It receives and reads each frame on the bus, but never sends an ACK or a frame. Thus
the other nodes cannot see it at all. Then forward each frame out on Ethernet to a collector:

```
CAN bus ─bus_capture_poll()→ sink ─protocore_forward_ingress()→ ETH send cb ─UDP→ collector
```

- **`services/bus_capture`** starts TWAI in `TWAI_MODE_LISTEN_ONLY`
  (`bus_capture_begin(tx, rx, bitrate, sink)`), and gives each `CanFrame` to your sink.
  `bus_capture_poll()` reads the RX queue from `loop()`.
- **`can_to_socketcan()`** (pure) formats a frame as a 16-byte Linux **SocketCAN** frame -
  big-endian `can_id` with the EFF (extended) / RTR flags, length, and data.
- **`services/forward`** is the bridge `CAN → ETH`. The Ethernet egress puts each SocketCAN frame in a
  libpcap record (`PROTOCORE_DLT_CAN_SOCKETCAN`), and sends it to the collector with `Udp.client->sendto()`.

On the collector, put one `protocore_pcap_global_header(..., PROTOCORE_DLT_CAN_SOCKETCAN)` first, and
**Wireshark** reads the stream as CAN.

The frame format (`can_to_socketcan`, the PCAP link type) is pure, and a host test covers it
(`pio test -e native_bus_capture`). The start of TWAI is for the ESP32 only, and it needs a CAN transceiver
(e.g. SN65HVD230) on the `CAN_TX_PIN` / `CAN_RX_PIN` GPIOs.

## A note on the build flag

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_BUS_CAPTURE=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_FORWARD=1 -DPROTOCORE_ENABLE_ETHERNET=1 -DETH_PHY_TYPE=ETH_PHY_LAN8720 -DETH_PHY_ADDR=1 -DETH_PHY_POWER=-1 -DETH_PHY_MDC=23 -DETH_PHY_MDIO=18 -DETH_CLK_MODE=ETH_CLOCK_GPIO0_IN -DMAX_CONNS=2" \
  --lib="." examples/Peripherals/CanCapture/CanCapture.ino
```

In the Arduino IDE the `build_opt.h` beside this sketch sets the flags for you.
