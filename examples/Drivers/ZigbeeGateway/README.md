# ZigbeeGateway - a Zigbee (EZSP/ASH) NCP bridged to the gateway

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_ZIGBEE`, `PROTOCORE_ENABLE_GATEWAY`

## What this example teaches

A **Zigbee** network connected to the [gateway](../RadioGateway/README.md), through a Silicon Labs
**EmberZNet** network co-processor (NCP). The NCP uses **EZSP** over the **ASH** data link protocol on a
UART. This sends a reset to the NCP and reads its ASH frames. It sends a DATA frame with an EZSP callback
(a received Zigbee message) through the bridge to the network side.

```
Zigbee NCP --UART--> protocore_ash_frame_decode() --> EZSP payload -> protocore_gateway_uplink()
                                                                 |
                                          envelope + topic  zigbee/0/<node>
                                                                 |
                                                  northbound publish (MQTT/HTTP/WS)
```

ASH puts each frame in the form `[control | payload | CRC16]`. It does the stuffing of the reserved control
bytes, and ends with a Flag `0x7E`. `services/radio/zigbee` does the frame format:

```cpp
embed_u8 control, payload[128]; embed_u16 plen;
int n = protocore_ash_frame_decode(buf, len, &control, payload, sizeof(payload), &plen);
if (n > 0 && (control & 0x80) == 0 /* HislipMsg::DATA frame */)
    protocore_gateway_uplink(0, node, payload, plen, 0);
```

`protocore_ash_frame_encode()` builds a frame the same way (this sketch sends an ASH `RST` at boot).
The CRC is CRC-16/CCITT. The host test `test/test_zigbee` checks the codec against the documented RST frame
(`C0 38 BC 7E`) and the byte stuffing.

The decode of the EZSP command _inside_ a DATA frame is work for the application. That is the version
negotiation, the ACK and sequence numbers, and the `incomingMessageHandler` fields. This sketch sends the
raw EZSP payload through the bridge, to show the transport path.

## Wiring (ESP32 <-> Zigbee NCP)

| NCP | ESP32        |
| --- | ------------ |
| TX  | GPIO 16 (RX) |
| RX  | GPIO 17 (TX) |
| VCC | 3V3          |
| GND | GND          |

115200 8N1 (an EFR32 / EM357 NCP; RTS/CTS optional).

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_ZIGBEE=1 -DPROTOCORE_ENABLE_GATEWAY=1 -DMAX_CONNS=2" \
  --lib="." examples/Drivers/ZigbeeGateway/ZigbeeGateway.ino
```
