# EnOceanGateway - an EnOcean (ESP3) radio bridged to the gateway

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_ENOCEAN`, `PROTOCORE_ENABLE_GATEWAY`

## What this example teaches

A **UART** radio connected to the [gateway](../RadioGateway/README.md). It is for the 868 MHz switches and
sensors of EnOcean, which take their energy from their environment. A serial gateway module (TCM 310 /
USB 300) gets to them, and streams each **ESP3** telegram at 57600 baud.

The SPI radios ([LoRa](../LoRaGateway/README.md), [nRF24](../Nrf24Gateway/README.md)) have a chip driver,
but this has none. The module does the RF, and thus the "driver" is only the **ESP3 frame codec**.

```
TCM310 --UART--> protocore_esp3_parse() --> RADIO_ERP1 sender + payload -> protocore_gateway_uplink()
                                                                       |
                                                envelope + topic  enocean/0/<sender>
                                                                       |
                                                        northbound publish (MQTT/HTTP/WS)
```

An ESP3 telegram is `0x55 | data-len(2) | opt-len(1) | type(1) | CRC8H | data | opt | CRC8D`.
The codec collects the byte stream, and finds one telegram at a time. It verifies both CRC-8 values, and
finds the frame start again after bad bytes:

```cpp
protocore_esp3_packet pkt;
int n = protocore_esp3_parse(buf, len, &pkt);   // >0 = a telegram, 0 = need more, -1 = drop a byte
if (n > 0 && pkt.type == protocore_esp3_type::ESP3_RADIO_ERP1) {
    const embed_u8 *sender = pkt.data + pkt.data_len - 5;  // 4-byte id + status
    protocore_gateway_uplink(0, (sender[2] << 8) | sender[3], pkt.data, pkt.data_len - 5, 0);
}
```

`protocore_esp3_build()` puts a telegram together in the same way (to send a common command, or a
`teach-in` reply). The codec is pure, and you give it the UART bytes. The host test `test/test_enocean`
covers it fully: CRC-8 known answers, the round trip, malformed frames, and the new search for the frame
start.

## Wiring (ESP32 <-> EnOcean serial module)

| Module | ESP32        |
| ------ | ------------ |
| TX     | GPIO 16 (RX) |
| RX     | GPIO 17 (TX) |
| VCC    | 3V3          |
| GND    | GND          |

57600 8N1. Change `PIN_RX` / `PIN_TX` for your board.

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_ENOCEAN=1 -DPROTOCORE_ENABLE_GATEWAY=1 -DMAX_CONNS=2" \
  --lib="." examples/Drivers/EnOceanGateway/EnOceanGateway.ino
```
