# LoRaGateway - a real LoRa radio bridged to the gateway

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_LORA`, `PROTOCORE_ENABLE_GATEWAY`

## What this example teaches

The radio plugin half of [RadioGateway](../RadioGateway/README.md). In place of a simulated feed, this
drives a real **Semtech SX127x / RFM95-96** over SPI. It sends its frames through the bridge to the
[gateway](../RadioGateway/README.md).

```
RFM95 RX --SPI--> protocore_lora_recv() --> protocore_lora_frame_parse() --> protocore_gateway_uplink()
                                                              |
                                           envelope + topic  lora/0/<from>
                                                              |
                                                     northbound publish (MQTT/HTTP/WS)
```

The `services/radio/lora` module has two layers, and only the first is for specific hardware:

- **Driver** - the SX127x register protocol over a `protocore_lora_bus` (two callback functions that read /
  write a chip register). Here they are a few SPI transfers; that is the _only_ code tied
  to your board.
- **Codec** - `protocore_lora_frame_parse` / `protocore_lora_frame_build` handle the RadioHead 4-byte header
  (`to` / `from` / `id` / `flags`) that sits on top of the LoRa PHY, which has no header.

```cpp
protocore_lora_config cfg = {}; cfg.freq_hz = 915000000; cfg.spreading = 7; cfg.bandwidth = 7;
cfg.coding_rate = 1; cfg.sync_word = 0x12; cfg.tx_power = 17;
protocore_lora_init(&bus, &cfg);           // verifies the chip id, applies the config
protocore_lora_set_rx(&bus);               // listen

int n = protocore_lora_recv(&bus, buf, sizeof(buf), &rssi);   // -> a frame, or -1
protocore_lora_header h; const embed_u8 *payload; embed_u16 plen;
protocore_lora_frame_parse(buf, n, &h, &payload, &plen);
protocore_gateway_uplink(0, h.from, payload, plen, rssi);      // bridge northbound
```

A **downlink** (a command from the network side) is the mirror: `protocore_lora_frame_build()` then
`protocore_lora_send()`. The transmit callback of the gateway port drives it.

## Wiring (ESP32 <-> RFM95)

| RFM95 | ESP32   |
| ----- | ------- |
| SCK   | GPIO 18 |
| MISO  | GPIO 19 |
| MOSI  | GPIO 23 |
| NSS   | GPIO 5  |
| RST   | GPIO 14 |
| DIO0  | GPIO 26 |
| VCC   | 3V3     |
| GND   | GND     |

Change the `PIN_*` constants for your board. A production build starts RX from the DIO0
interrupt, and uses the DMA and FORWARD lane path (RadioGateway). This sketch does a poll, to stay simple.
It needs the module connected to actually receive. The host test `test/test_lora` covers the codec and the
register protocol.

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_LORA=1 -DPROTOCORE_ENABLE_GATEWAY=1 -DMAX_CONNS=2" \
  --lib="." examples/Drivers/LoRaGateway/LoRaGateway.ino
```
