# RadioGateway - bridge a southbound radio to the northbound stack

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_DMA`, `MMGR_ENABLE_DMA`, `MMGR_ACCEPT_DEFAULTS`,
`PROTOCORE_ENABLE_PREEMPT_QUEUE`, `PROTOCORE_ENABLE_GATEWAY`, `PROTOCORE_DMA_SIMULATE`

## What this example teaches

The top level of the input pipeline: a **wireless gateway**. A radio on the device side (LoRa / nRF24 /
Zigbee / ..., over SPI / I2C / UART) receives frames. The device sends them through a **bridge** to the web
stack: MQTT / HTTP / WebSocket.

```
radio RX --DMA--> callback --post--> FORWARD lane --> codec --> protocore_gateway_uplink()
                                                                     |
                                            envelope + topic  lora/<port>/<addr>
                                                                     |
                                                     northbound publish (MQTT/HTTP/WS)
```

Everything below the codec is a feature from earlier examples:

- **[DMA](../../Peripherals/DmaIngest/README.md)** reads the bytes of the radio into a static buffer, and
  signals the end of the transfer.
- The **[FORWARD lane](../../Foundation/PreemptLanes/README.md)** carries the frame off the
  interrupt to a task.
- A very small **codec for each radio** turns raw bytes into a frame with an address. Here the first two
  bytes are the source node address, and the other bytes are the payload.
- The **gateway** (`services/radio/gateway`) puts it in an envelope, and publishes it.

## The gateway

Register each radio as a **port** (with an optional transmit callback for downlink), and
install the **uplink** - the northbound publish:

```cpp
protocore_gateway_port_config p = {};
p.port_id = 0; p.kind = protocore_gateway_kind::PROTOCORE_GW_LORA; p.tx = radio_tx; // tx = the radio's send()
protocore_gateway_add_port(&p);
protocore_gateway_set_uplink_cb(northbound_publish, nullptr);       // e.g. mqtt.publish(...)
protocore_gateway_set_topic_prefix("lora");

// a frame arrived from node 0x42 on port 0:
protocore_gateway_uplink(0, 0x42, payload, len, rssi);           // -> publishes lora/0/66
```

- **Envelope**: each uplink builds a `protocore_gateway_msg` with the source address, port, RSSI,
  and a sequence number. `protocore_gateway_topic()` formats a routing key `<prefix>/<port>/<addr>`.
- **Downlink**: `protocore_gateway_downlink(port, dst_addr, payload, len)` sends a command from the
  network side back out of the radio, through the transmit callback of the port.
- **Rate cap**: the `rate_cap` of each port (frames/second) puts a limit on a radio that sends too much.
  The gateway drops each frame above the cap, and does not block.
- **It fails closed**: the gateway drops the frame and counts it (`protocore_gateway_get_stats()`). It
  does this when there is no sink, when the port is unknown, when the cap is full, or when a callback
  refuses it. It never blocks.

The radio TX and the publish to the network side are **callback functions**. Thus this runs with no radio
hardware. The sketch gives simulated frames to the DMA simulator, and writes each publish. A real build
uses the SPI RX of the module in place of the simulator, and an MQTT client in place of the publish. The
pipeline does not change.

Storage is static (zero heap): `PROTOCORE_GW_MAX_PORTS` ports.

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DMA=1 -DMMGR_ENABLE_DMA=1 -DMMGR_ACCEPT_DEFAULTS=1 -DPROTOCORE_ENABLE_PREEMPT_QUEUE=1 -DPROTOCORE_ENABLE_GATEWAY=1 -DPROTOCORE_DMA_SIMULATE=1 -DMAX_CONNS=2" \
  --lib="." examples/Drivers/RadioGateway/RadioGateway.ino
```
