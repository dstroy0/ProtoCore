# EthernetW5500 - run the server over a W5500 SPI Ethernet module

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_ETHERNET`, `PROTOCORE_ETH_W5500`, `PROTOCORE_ETH_W5500_*`

## What this example teaches

The RMII path ([Ethernet](../Ethernet)) needs a chip with an Ethernet MAC in the chip. The
**ESP32-S3 has no RMII MAC**. Thus a wired link there uses an **SPI Ethernet controller** - the
WIZnet **W5500** - over the HSPI bus. With `PROTOCORE_ETH_W5500=1`, `Physical.eth_init` calls the
arduino-esp32 3.x ETH SPI API (`ETH.begin(ETH_PHY_W5500, ...)`); once the link has a DHCP IP the
server accepts on it with no other change:

```cpp
Physical.eth_init(protocore_physical_span());          // ETH.begin(ETH_PHY_W5500, ...) with the PROTOCORE_ETH_W5500_* pins
while (!protocore_physical_eth_up()) delay(250);
// ... begin_http(80, EMBED_NULL) - now serving over W5500 Ethernet
```

Nothing else changes. The egress report already puts the wired route in the class
`protocore_if_kind::PROTOCORE_IF_ETH`. Thus `Physical.egress`, the STA/AP/ETH interface filter of
each route, and each protocol work over the link when it has an IP.

## Wiring (ESP32-S3-DevKitC, HSPI)

The pins come from the `PROTOCORE_ETH_W5500_*` build flags in [`build_opt.h`](build_opt.h):

| Signal | GPIO | Flag                       |
| ------ | ---- | -------------------------- |
| `CS`   | `7`  | `PROTOCORE_ETH_W5500_CS`   |
| `RST`  | `6`  | `PROTOCORE_ETH_W5500_RST`  |
| `INT`  | `5`  | `PROTOCORE_ETH_W5500_INT`  |
| `SCLK` | `12` | `PROTOCORE_ETH_W5500_SCK`  |
| `MOSI` | `11` | `PROTOCORE_ETH_W5500_MOSI` |
| `MISO` | `13` | `PROTOCORE_ETH_W5500_MISO` |

Plus `VCC 3V3` and `GND`. Set the flags for your own wiring. See the
[hardware connection guide](../../../docs/HARDWARE_HOOKUP.md) for all the pins.

## SPI clock and throughput

`PROTOCORE_ETH_W5500_SPI_MHZ` sets the SPI clock (default `20`). The SPI sets the limit of the throughput, and not the PHY. On an ESP32-S3 it is ~7.2 Mbit/s at 20 MHz and
~8.2 Mbit/s at 24 MHz. At ~30 MHz it stops near the internal limit of the W5500, ~8.3 Mbit/s. A higher
clock needs clean, short wires. With breadboard wires, long transfers stay reliable to ~24 MHz, and above
~33 MHz the SPI reads have errors.

Keep the default unless the W5500 is on a short, clean PCB trace.

A download of 200 MB at the default of 20 MHz completes with each byte correct. For a speed near 100
Mbit, use an RMII PHY (LAN8720, [Ethernet](../Ethernet)). The W5500 gives less speed, but it needs no MAC in
the chip. See [`FEATURE_PERFORMANCE.md`](../../../docs/FEATURE_PERFORMANCE.md) for all the clock and
throughput measurements.

## Core requirement

W5500 SPI Ethernet is **arduino-esp32 3.x only** - the 2.x ETH library has no W5500 support
(`ETH_PHY_W5500` has no definition there). Build this with the `arduino-cli` / IDF-5.x core.

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32-s3-devkitc-1 --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_ETHERNET=1 -DPROTOCORE_ETH_W5500=1 -DPROTOCORE_ETH_W5500_CS=7 -DPROTOCORE_ETH_W5500_RST=6 -DPROTOCORE_ETH_W5500_INT=5 -DPROTOCORE_ETH_W5500_SCK=12 -DPROTOCORE_ETH_W5500_MISO=13 -DPROTOCORE_ETH_W5500_MOSI=11 -DMAX_CONNS=4" \
  --lib="." examples/Peripherals/EthernetW5500/EthernetW5500.ino
```

(The Arduino IDE reads the flags from `build_opt.h` beside the sketch automatically.)
