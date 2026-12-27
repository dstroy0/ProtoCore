# NfcGateway - a PN532 NFC reader bridged to the gateway

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_PN532`, `PROTOCORE_ENABLE_GATEWAY`

## What this example teaches

An **NFC/RFID** reader plugged into the [gateway](../RadioGateway/README.md) - the
very common NXP **PN532**, over I2C. A tag scan becomes an event to the network side: the code puts the tag
UID in an envelope, and publishes it.

```
tag scan --PN532/I2C--> protocore_pn532_parse_frame() -> UID -> protocore_gateway_uplink()
                                                       |
                                    envelope + topic  nfc/0/<target>
                                                       |
                                           northbound publish (MQTT/HTTP/WS)
```

The only code for this hardware is the I2C carry of the frame bytes. The PN532 protocol -
build a command, verify the 6-byte ACK, parse the response - is `services/pn532`:

```cpp
embed_u8 frame[32];
embed_u16 n = protocore_pn532_build_frame(PN532_TFI_HOST, cmd, cmd_len, frame, sizeof(frame));
// ... write frame over I2C, read back ...
if (protocore_pn532_is_ack(ack, 6)) { /* command accepted */ }
embed_u8 tfi; const embed_u8 *pd; embed_u8 pdlen;
if (protocore_pn532_parse_frame(resp, r, &tfi, &pd, &pdlen) > 0) { /* pd = response PData */ }
```

Each frame is `00 00 FF | LEN | LCS | TFI | PData | DCS | 00`, with a length checksum and a data
checksum, and the codec verifies both. This sketch runs GetFirmwareVersion at boot, to confirm the chip.
Then it does a poll of `InListPassiveTarget`, and sends the UID of each detected tag through the bridge. A
host test checks the codec against the documented command and response frames in `test/test_pn532`.

## Wiring (ESP32 <-> PN532, I2C mode)

| PN532 | ESP32   |
| ----- | ------- |
| SDA   | GPIO 21 |
| SCL   | GPIO 22 |
| VCC   | 3V3     |
| GND   | GND     |

Set the PN532's DIP switches to I2C. Its I2C address is `0x24`.

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_PN532=1 -DPROTOCORE_ENABLE_GATEWAY=1 -DMAX_CONNS=2" \
  --lib="." examples/Drivers/NfcGateway/NfcGateway.ino
```
