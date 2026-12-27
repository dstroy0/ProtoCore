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
static int protocore_pn532_command(const embed_u8 *cmd, embed_u8 cmd_len, embed_u8 *resp, embed_u8 protocore_resp_cap,
                            const embed_u8 **pdata, embed_u8 *pdata_len)
{
    embed_u8 frame[16 + 8];
    Pn532V.build_frame_args.tfi = PN532_TFI_HOST;
    Pn532V.build_frame_args.data = cmd;
    Pn532V.build_frame_args.len = cmd_len;
    Pn532V.build_frame_args.out = frame;
    Pn532V.build_frame_args.cap = EMBED_SIZEOF(frame);
    Pn532.build_frame(pn532_work);
    embed_u16 n = Pn532V.len;
    if (n == 0 || !protocore_pn532_write(frame, (embed_u8)n))
    {
        return -1;
    }
    delay(2);
    embed_u8 ack[8];
    if (protocore_pn532_read(ack, 6) < 6)
    {
        return -1;
    }
    Pn532V.is_ack_args.raw = ack;
    Pn532V.is_ack_args.len = 6;
    Pn532.is_ack(pn532_work);
    if (!Pn532V.ok)
    {
        return -1;
    }
    delay(5);
    int r = protocore_pn532_read(resp, protocore_resp_cap);
    if (r <= 0)
    {
        return -1;
    }
    embed_u8 tfi = 0;
    Pn532V.parse_frame_args.raw = resp;
    Pn532V.parse_frame_args.len = (embed_u16)r;
    Pn532V.parse_frame_args.tfi = &tfi;
    Pn532V.parse_frame_args.pdata = pdata;
    Pn532V.parse_frame_args.pdata_len = pdata_len;
    Pn532.parse_frame(pn532_work);
    return Pn532V.n > 0 ? 0 : -1;
}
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
