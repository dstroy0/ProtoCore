# SigfoxUplink - send a tiny reading over the Sigfox 0G network

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_SIGFOX`

## What this example teaches

The one radio that goes in the _opposite_ direction from the gateway examples. The device does not send a
radio to the network side. It sends a very small **uplink** message itself (<= 12 bytes, ~140 each day),
over the **Sigfox** 0G network directly to the cloud. That is telemetry at very low power, from places with
no Wi-Fi. **AT commands** over UART drive a Wisol / Murata Sigfox modem. The only code for this hardware is
the UART carry.

```
reading --protocore_sigfox_build_uplink()--> "AT$SF=<hex>" --UART--> modem --> Sigfox cloud
                                                modem reply --> protocore_sigfox_parse_response()
```

`services/sigfox` is a pure AT-command codec:

```cpp
embed_u16 n = Sigfox.build_uplink(sigfox_work, payload, EMBED_SIZEOF(payload), cmd, EMBED_SIZEOF(cmd));
if (n > 0)
{
    Serial2.write((const embed_u8 *)cmd, n); // "AT$SF=xxxxxxxx\r\n"
    protocore_sigfox_result r = read_reply(10000); // an uplink takes ~6 s
    Serial.printf("uplink #%u: %s\n", g_seq,
                  r == protocore_sigfox_result::SIGFOX_OK      ? "OK"
                  : r == protocore_sigfox_result::SIGFOX_ERROR ? "ERROR"
                                                        : "timeout");
    g_seq++;
}

protocore_sigfox_result r = Sigfox.parse_response(sigfox_work, buf, n);
```

The payload is in hexadecimal (capital letters, two digits for each byte). The response goes into a class:
OK, ERROR, or not complete yet. The host test `test/test_sigfox` covers the codec.

## Wiring (ESP32 <-> Sigfox modem)

| Modem | ESP32        |
| ----- | ------------ |
| TX    | GPIO 16 (RX) |
| RX    | GPIO 17 (TX) |
| VCC   | 3V3          |
| GND   | GND          |

9600 8N1. To actually transmit, it needs a Sigfox modem, and an active Sigfox
contract for the region.

## A note on the build flag

The flag must reach the library build. Thus pass it as a build flag:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_SIGFOX=1 -DMAX_CONNS=2" \
  --lib="." examples/Drivers/SigfoxUplink/SigfoxUplink.ino
```
