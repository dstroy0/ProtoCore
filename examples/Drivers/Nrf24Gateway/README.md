# Nrf24Gateway - a real nRF24L01+ radio bridged to the gateway

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_NRF24`, `PROTOCORE_ENABLE_GATEWAY`

## What this example teaches

A second radio driver plugged into the [gateway](../RadioGateway/README.md) - the
very common **Nordic nRF24L01+** 2.4 GHz module, of low cost. It shows that a different bus shape fits the
same gateway. The [SX127x](../LoRaGateway/README.md) uses plain register reads and writes. The nRF24 uses
an **SPI command protocol** and a separate **CE** pin. Thus its `nrf_bus` carries an SPI transfer and a CE
callback.

```
nRF24 RX --SPI--> protocore_nrf24_recv() -> pipe + payload -> protocore_gateway_uplink(port, pipe, ...)
                                                           |
                                        envelope + topic  nrf24/0/<pipe>
                                                           |
                                                  northbound publish (MQTT/HTTP/WS)
```

The nRF24 does its own **hardware address** work: the source of a received frame is the **pipe number** it
arrived on. Thus there is no header in the payload (no codec), and the pipe is the address that the code
gives to `protocore_gateway_uplink()`. Each payload has a **static width** (`PROTOCORE_NRF24_PAYLOAD`,
default 32), and the code fills a short send with zero bytes.

```cpp
nrf_config cfg = {};
cfg.address = ADDRESS;
cfg.channel = 76;
cfg.data_rate = 0; // 1 Mbps
cfg.tx_power = 3;  // 0 dBm
if (!Nrf24.init(nrf24_work, &g_bus, &cfg))
{
    Serial.println("no nRF24L01+ found on SPI - check wiring");
    return;
}

Nrf24.set_rx(nrf24_work, &g_bus);

int n = Nrf24.recv(nrf24_work, &g_bus, buf, EMBED_SIZEOF(buf), &pipe);
if (n > 0)
{
    Gateway.uplink(protocore_gateway_span(), RADIO_PORT, pipe, buf, (embed_u16)n, 0); // pipe = source address
}
```

## Wiring (ESP32 <-> nRF24L01+)

| nRF24 | ESP32   |
| ----- | ------- |
| SCK   | GPIO 18 |
| MISO  | GPIO 19 |
| MOSI  | GPIO 23 |
| CSN   | GPIO 5  |
| CE    | GPIO 4  |
| VCC   | 3V3     |
| GND   | GND     |

Change the `PIN_*` constants for your board (a 10 uF capacitor across VCC/GND
helps with the TX current spikes of the module). It needs the module connected to actually receive. The
host test `test/test_nrf24` covers the SPI command protocol.

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_NRF24=1 -DPROTOCORE_ENABLE_GATEWAY=1 -DMAX_CONNS=2" \
  --lib="." examples/Drivers/Nrf24Gateway/Nrf24Gateway.ino
```
