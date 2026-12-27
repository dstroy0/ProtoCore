# ZWaveGateway - a Z-Wave mesh bridged to the gateway

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_ZWAVE`, `PROTOCORE_ENABLE_GATEWAY`

## What this example teaches

A **Z-Wave** mesh plugged into the [gateway](../RadioGateway/README.md) through a
Silicon Labs 500 / 700 series controller, which uses its **Serial API** over UART. When a node reports,
we get the source node id and the payload, and publish them to the network side.

```
Z-Wave mesh --UART--> protocore_zwave_parse_frame() --> node + payload -> protocore_gateway_uplink()
                                                                     |
                                              envelope + topic  zwave/0/<node>
                                                                     |
                                                      northbound publish (MQTT/HTTP/WS)
```

A Serial API **data frame** is `SOF | LEN | Type | Command | Data | Checksum`. The receiver answers each one with a
single **ACK** byte (or NAK / CAN). `services/radio/zwave` makes the frames and verifies them:

```cpp
embed_u8 type, cmd, pdlen; const embed_u8 *pd;
int n = protocore_zwave_parse_frame(buf, len, &type, &cmd, &pd, &pdlen);  // >0 / need-more / -1
if (n > 0) {
    Serial2.write((embed_u8)ZWAVE_ACK);              // acknowledge the frame
    if (cmd == 0x04 /* ApplicationCommandHandler */)
        protocore_gateway_uplink(0, pd[1] /* node */, &pd[3], pdlen - 3, 0);
}
```

`protocore_zwave_build_frame()` puts a command together in the same way (this sketch sends GetVersion at
boot). The checksum is `0xFF`, with an XOR of each byte from LEN to the last data byte. A host test checks
the codec against the documented GetVersion frame (`01 03 00 15 E9`) in `test/test_zwave`.

## Wiring (ESP32 <-> Z-Wave controller)

| Controller | ESP32        |
| ---------- | ------------ |
| TX         | GPIO 16 (RX) |
| RX         | GPIO 17 (TX) |
| VCC        | 3V3          |
| GND        | GND          |

115200 8N1 (a ZM5304 / EFR32 module, or the UART of a UZB stick).

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_ZWAVE=1 -DPROTOCORE_ENABLE_GATEWAY=1 -DMAX_CONNS=2" \
  --lib="." examples/Drivers/ZWaveGateway/ZWaveGateway.ino
```
