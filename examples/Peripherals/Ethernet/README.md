# Ethernet - run the server over a wired Ethernet PHY

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_ETHERNET`, `ETH_PHY_*`

## What this example teaches

Some sites want a **wired** uplink. Examples are a PoE camera, a controller in a panel, and a factory with
much RF noise. Each other place that cannot depend on Wi-Fi also wants it. With `PROTOCORE_ENABLE_ETHERNET` the physical
layer gains `Physical.eth_init` alongside `Physical.wifi_init`:

```cpp
Physical.eth_init(protocore_physical_span());          // ETH.begin() with the ETH_PHY_* build-flag config
while (!protocore_physical_eth_up()) delay(250);
// ... begin_http(80, EMBED_NULL) - now serving over Ethernet
```

It is a thin wrapper over the Arduino **ETH** library, for an RMII PHY (LAN8720 / TLK110 / RTL8201 /
DP83848). Nothing else changes. The egress report already puts a wired route in the class
`PROTOCORE_IF_ETH`. Thus `Physical.egress`, the STA/AP/ETH interface filter of each route, and each
protocol work over the wired link when it has an IP. Wi-Fi and Ethernet can also run together (two
interfaces), and the stack selects the default route.

## PHY configuration

The PHY pins, address, type, and clock source come from the standard `ETH_PHY_*` build
flags (they are different on each board). The values of this example are for a usual LAN8720:

| Flag            | Value                |
| --------------- | -------------------- |
| `ETH_PHY_TYPE`  | `ETH_PHY_LAN8720`    |
| `ETH_PHY_ADDR`  | `1`                  |
| `ETH_PHY_POWER` | `-1` (none)          |
| `ETH_PHY_MDC`   | `23`                 |
| `ETH_PHY_MDIO`  | `18`                 |
| `ETH_CLK_MODE`  | `ETH_CLOCK_GPIO0_IN` |

Common boards are different. For example, **WT32-ETH01** uses `ETH_PHY_POWER=16`, and `Olimex ESP32-POE`
uses `ETH_PHY_ADDR=0 ETH_PHY_POWER=12 ETH_CLK_MODE=ETH_CLOCK_GPIO17_OUT`. Set the flags for
your hardware.

## ESP32-P4 (verified)

On the **ESP32-P4** the RMII PHY drives the P4's built-in EMAC (no external SPI chip). A board
whose arduino-esp32 variant already defines the `ETH_PHY_*` pins needs **no** `ETH_PHY_*` flags. The
`ETH.begin()` with no arguments in `Physical.eth_init` gets them.

**Verified on hardware**, on a **Waveshare ESP32-P4-POE-ETH**, built with arduino-esp32 3.x. That board
has an IP101 PHY on the board: `MDC=31 MDIO=52 POWER=51`, `EMAC_CLK_EXT_IN`, PHY address 0. The link came
up at 100M full duplex with DHCP, and the server answered HTTP over wired Ethernet only:

```sh
# arduino-esp32 3.x; the waveshare_p4_poe_eth variant supplies the IP101 pins, so only the library
# flag is needed:
arduino-cli compile --fqbn esp32:esp32:waveshare_p4_poe_eth \
  --build-property "compiler.cpp.extra_flags=-DPROTOCORE_ENABLE_ETHERNET=1" \
  examples/Peripherals/Ethernet/Ethernet.ino
```

For a P4 board with no variant, give the pins explicitly (from the schematic of the board),
e.g. `-DPROTOCORE_ENABLE_ETHERNET=1 -DETH_PHY_TYPE=ETH_PHY_IP101 -DETH_PHY_ADDR=0 -DETH_PHY_MDC=31 -DETH_PHY_MDIO=52 -DETH_PHY_POWER=51 -DETH_CLK_MODE=EMAC_CLK_EXT_IN`.

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_ETHERNET=1 -DETH_PHY_TYPE=ETH_PHY_LAN8720 -DETH_PHY_ADDR=1 -DETH_PHY_POWER=-1 -DETH_PHY_MDC=23 -DETH_PHY_MDIO=18 -DETH_CLK_MODE=ETH_CLOCK_GPIO0_IN -DMAX_CONNS=2" \
  --lib="." examples/Peripherals/Ethernet/Ethernet.ino
```
